use crate::{control::Result, registers::*, Io, Layout, Link, Model};
pub(crate) fn mdio(io: &impl Io, phy: u32, reg: u16, write: Option<u16>) -> Result<u16> {
    let command = write.map_or(PHY_READ, |value| PHY_WRITE | u32::from(value));
    io.write(MDIC, command | (phy << 21) | (u32::from(reg) << 16));
    if !io.wait(MDIC, PHY_READY, PHY_READY, 640, 50) {
        return Err("MDIO timed out");
    }
    let reply = io.read(MDIC);
    if reply & PHY_ERROR != 0 || (reply >> 16) & 31 != u32::from(reg) {
        return Err("MDIO failed");
    }
    Ok(reply as u16)
}

fn exit_ulp(io: &impl Io) -> Result<()> {
    for ((page, reg), clear, set) in [
        (SMB_CONTROL, SMB_FORCE, 0),
        (POWER_CONTROL, 0, K1),
        (ULP_CONTROL, ULP_OPTIONS, 0),
    ] {
        mdio(io, 1, PHY_PAGE, Some(page << 5))?;
        let value = (mdio(io, 1, reg, None)? & !clear) | set;
        mdio(io, 1, reg, Some(value))?;
        if page == SMB_CONTROL.0 {
            io.change(CTRL_EXT, FORCE_SMBUS, 0);
        }
        if page == ULP_CONTROL.0 {
            mdio(io, 1, reg, Some(value | ULP_START))?;
        }
    }
    io.change(FEXTNVM7, SMB_PERST, 0);
    Ok(())
}

/// SWSM serializes changes to SW_FW_SYNC across functions. Firmware
/// claims resources in the high half, drivers in the low half.
fn semaphore(io: &impl Io) -> Result<()> {
    if !io.wait(SWSM, SMBI, 0, 2000, 50) {
        return Err("another function owns the hardware semaphore");
    }
    for _ in 0..2000 {
        io.change(SWSM, 0, SWESMBI);
        if io.read(SWSM) & SWESMBI != 0 {
            return Ok(());
        }
        io.delay(50);
    }
    io.change(SWSM, SMBI | SWESMBI, 0);
    Err("firmware denied the hardware semaphore")
}

impl Model {
    /// Hold ownership across a complete transaction, including page restore.
    pub(crate) fn owned<T>(
        &self,
        io: &impl Io,
        nvm: bool,
        operation: impl FnOnce() -> Result<T>,
    ) -> Result<T> {
        if !self.advanced() {
            if self.integrated() && !io.wait(EXTCNF, SWFLAG, 0, 100, 1000) {
                return Err("firmware owns PHY");
            }
            for _ in 0..100 {
                io.change(EXTCNF, 0, SWFLAG);
                if io.read(EXTCNF) & SWFLAG != 0 {
                    let answer = operation();
                    io.change(EXTCNF, SWFLAG, 0);
                    return answer;
                }
                io.delay(1000);
            }
            return Err("PHY semaphore denied");
        }
        let mask = if nvm {
            EEPROM_LOCK
        } else if self.layout == Layout::MultiGig {
            PHY_LOCK[0]
        } else {
            PHY_LOCK[((io.read(STATUS) >> PORT_SHIFT) & 3) as usize]
        };
        for _ in 0..200 {
            semaphore(io)?;
            let claims = io.read(SW_FW_SYNC);
            let busy = claims & (mask | (mask << 16)) != 0;
            if !busy {
                io.write(SW_FW_SYNC, claims | mask);
            }
            io.change(SWSM, SMBI | SWESMBI, 0);
            if !busy {
                let answer = operation();
                semaphore(io)?;
                io.change(SW_FW_SYNC, mask, 0);
                io.change(SWSM, SMBI | SWESMBI, 0);
                return answer;
            }
            io.delay(5000);
        }
        Err("firmware owns the requested resource")
    }

    /// The PCH has separate addresses for page zero and vendor pages.
    fn phy(&self) -> u32 {
        if self.integrated() {
            2
        } else if self.layout == Layout::MultiGig {
            0
        } else {
            1
        }
    }

    /// A management session can prohibit both a PHY reset and a link restart.
    fn blocked(&self, io: &impl Io) -> bool {
        if self.integrated() {
            io.read(FWSM) & RESET_ALLOWED == 0
        } else {
            io.read(MANC) & BLOCK_RESET != 0
        }
    }

    /// Wake the PHY and start copper autonegotiation without waiting for link.
    pub fn negotiate(&self, io: &impl Io) -> Result<()> {
        let ulp = self.flush_required() || self.layout == Layout::LowPower;
        let managed = self.integrated() && io.read(FWSM) & FW_VALID != 0;
        if managed && ulp {
            io.change(H2ME, ULP, ENFORCE);
            let awake = io.wait(FWSM, ULP_DONE, 0, 250, 10_000);
            io.change(H2ME, ENFORCE, 0);
            if !awake {
                return Err("management engine did not exit ULP");
            }
        }
        if self.blocked(io) {
            return Ok(());
        }
        if self.layout == Layout::SinglePort && io.read(EECD) & FLASH_PRESENT == 0 {
            let word = self.owned(io, true, || Ok(pll_word(io)))?;
            self.owned(io, false, || calibrate(io, word))?;
        }
        self.owned(io, false, || {
            if ulp && !managed {
                // A port left in ULP may only answer over SMBus. Pulse
                // LANPHYPC with firmware ownership before selecting pages.
                io.change(FEXTNVM3, PHY_COUNTER, PHY_50MS);
                io.change(CTRL, PHY_VALUE, PHY_OVERRIDE);
                io.flush();
                io.delay(15);
                io.change(CTRL, PHY_OVERRIDE, 0);
                io.flush();
                if !io.wait(CTRL_EXT, LCD_READY, LCD_READY, 20, 5000) {
                    io.warning("PHY power cycle timed out");
                }
                io.delay(30_000);
                let result = exit_ulp(io).or_else(|_| {
                    io.change(CTRL_EXT, 0, FORCE_SMBUS);
                    io.delay(50_000);
                    let retry = exit_ulp(io);
                    io.change(CTRL_EXT, FORCE_SMBUS, 0);
                    retry
                });
                let restored = mdio(io, 1, PHY_PAGE, Some(0));
                result?;
                restored?;
            }
            if self.integrated() {
                self.wake_pch(io)?;
            } else if self.advanced() {
                self.wake_discrete(io);
            }
            let phy = self.phy();
            let change = |reg, clear: u16, set: u16| {
                let value = (mdio(io, phy, reg, None)? & !clear) | set;
                mdio(io, phy, reg, Some(value))
            };
            match self.layout {
                Layout::DualPort => {
                    change(CROSSOVER, 0, IGP_AUTO_CROSSOVER)?;
                }
                Layout::Desktop => setup_bm(io)?,
                Layout::SinglePort => {
                    change(M88_CONTROL, 0, M88_CROSSOVER | M88_CRS)?;
                }
                Layout::MultiGig => {}
                _ => {
                    change(COPPER_CONFIG, 0, ASSERT_CRS | DOWNSHIFT)?;
                    change(CROSSOVER, CROSSOVER_MASK, AUTO_CROSSOVER)?;
                }
            }
            let mode = mdio(io, phy, PHY_CONTROL, None)?;
            if mode == u16::MAX {
                return Err("no copper PHY");
            }
            let old = mdio(io, phy, ADVERTISE, None)?;
            let offer = old | COPPER_MODES | PAUSE | ASYM;
            let gig = mdio(io, phy, GIG_CONTROL, None)?;
            let full = (gig & !GIG_HALF) | GIG_FULL;
            let mut changed = offer != old || full != gig;
            if self.layout == Layout::MultiGig {
                let result = advertise_multigig(io);
                let restored = mdio(io, phy, MMD_ACCESS, Some(0));
                changed |= result?;
                restored?;
            }
            if changed {
                mdio(io, phy, ADVERTISE, Some(offer))?;
                mdio(io, phy, GIG_CONTROL, Some(full))?;
            }
            if changed
                || mode & (POWER_DOWN | ISOLATE | NEGOTIATE) != NEGOTIATE
                || io.read(STATUS) & UP == 0
            {
                mdio(
                    io,
                    phy,
                    PHY_CONTROL,
                    Some((mode & !(POWER_DOWN | ISOLATE)) | NEGOTIATE | RESTART),
                )?;
            }
            Ok(())
        })
    }

    /// Leave low-power link mode and keep idle signaling disabled until
    /// the driver supports negotiating EEE with the link partner.
    fn wake_discrete(&self, io: &impl Io) {
        if matches!(self.layout, Layout::Server | Layout::MultiGig) {
            let ctrl = io.read(CTRL);
            io.write(CTRL, ctrl | PHY_RESET);
            io.flush();
            io.delay(100);
            io.write(CTRL, ctrl);
            io.flush();
            io.delay(100);
            if self.layout == Layout::Server {
                io.delay(10_000);
                io.change(PHY_PM, LOW_POWER_LINK, 0);
            } else if !io.wait(PHY_PM, PHY_READY_225, PHY_READY_225, 1000, 10) {
                io.warning("PHY reset completion timed out");
            }
        } else if self.layout != Layout::DualPort {
            io.change(PHY_PM, LOW_POWER_LINK, 0);
        }
        if matches!(
            self.layout,
            Layout::I350 | Layout::SinglePort | Layout::MultiGig
        ) {
            let extra = if self.layout == Layout::MultiGig {
                EEE_MULTIGIG
            } else {
                0
            };
            io.change(IPCNFG, EEE_ADVERTISE | extra, 0);
            io.change(EEER, EEE_ENABLE, 0);
        }
    }

    /// Two successive samples with both error counters saturated indicate
    /// a hung 82574 PHY. A busy semaphore or an MDIO error breaks the run.
    pub fn phy_hung(&self, io: &impl Io, previous: &mut bool) -> bool {
        let saturated = self.layout == Layout::Desktop
            && !self.blocked(io)
            && self
                .owned(io, false, || {
                    Ok(mdio(io, 1, RECEIVE_ERRORS, None)? == u16::MAX
                        && mdio(io, 1, GIG_STATUS, None)? & 255 == 255)
                })
                .unwrap_or(false);
        core::mem::replace(previous, saturated) && saturated
    }

    /// Run sleepable PHY work on a link transition. Never negotiate pause
    /// in half duplex or while the partner's advertisement is unknown.
    pub fn update_link(&self, io: &impl Io, link: Option<Link>) -> Result<()> {
        if self.integrated() {
            self.latency(io, link);
        }
        if self.blocked(io) {
            return Ok(());
        }
        self.owned(io, false, || {
            if self.integrated() {
                self.pch_link(io, link)?;
            }
            let mut flow = 0;
            if link.is_some_and(|l| l.full) {
                let ours = mdio(io, self.phy(), ADVERTISE, None)?;
                let theirs = mdio(io, self.phy(), PARTNER, None)?;
                if ours & theirs & PAUSE != 0 {
                    flow = RX_PAUSE | TX_PAUSE;
                } else if ours & theirs & ASYM != 0 {
                    if ours & PAUSE != 0 {
                        flow = RX_PAUSE;
                    } else if theirs & PAUSE != 0 {
                        flow = TX_PAUSE;
                    }
                }
            }
            if io.read(FCRTH) == 0 {
                flow &= !TX_PAUSE;
            }
            io.change(CTRL, RX_PAUSE | TX_PAUSE, flow);
            Ok(())
        })
    }
}

// On the second BM revision the PHY latches downshift only after
// a reset with it off followed by a reset with it on.
fn setup_bm(io: &impl Io) -> Result<()> {
    let commit = || {
        let mode = mdio(io, 1, PHY_CONTROL, None)?;
        mdio(io, 1, PHY_CONTROL, Some(mode | PHY_SOFT_RESET))?;
        for _ in 0..100 {
            io.delay(100);
            if mdio(io, 1, PHY_CONTROL, None)? & PHY_SOFT_RESET == 0 {
                return Ok(());
            }
        }
        Err("PHY software reset timed out")
    };
    let control = (mdio(io, 1, M88_CONTROL, None)? | M88_CROSSOVER) & !REVERSE_POLARITY;
    let rev2 = mdio(io, 1, PHY_REVISION, None)? == BM_REV2;
    if rev2 {
        mdio(io, 1, M88_CONTROL, Some(control & !BM_DOWNSHIFT))?;
        commit()?;
    }
    mdio(io, 1, M88_CONTROL, Some(control | BM_DOWNSHIFT))?;
    if rev2 {
        mdio(io, 1, BIAS_SELECT, Some(3))?;
        mdio(io, 1, BIAS_DATA, Some(0))?;
    }
    commit()
}

fn advertise_multigig(io: &impl Io) -> Result<bool> {
    mdio(io, 0, MMD_ACCESS, Some(MMD_AN))?;
    mdio(io, 0, MMD_DATA, Some(MULTIGIG_AN))?;
    mdio(io, 0, MMD_ACCESS, Some(MMD_DATA_MODE | MMD_AN))?;
    let old = mdio(io, 0, MMD_DATA, None)?;
    mdio(io, 0, MMD_DATA, Some(old | MULTIGIG_FULL))?;
    Ok(old & MULTIGIG_FULL == 0)
}

// Internal NVM records are variable length. Skip the data of CSR and
// signature records so it cannot be mistaken for an autoload command.
fn pll_word(io: &impl Io) -> u32 {
    let mut i = 0;
    while i < 64 {
        let record = io.read(INVM + 4 * i);
        i += 1;
        match record & 7 {
            0 => break,
            1 if (record >> 9) & 127 == PLL_WORD => return record >> 16,
            2 => i += 1,
            4 => i += 8,
            _ => {}
        }
    }
    PLL_DEFAULT
}

fn calibrate(io: &impl Io, word: u32) -> Result<()> {
    let cfg = io.read(MDIC_CONFIG);
    io.write(MDIC_CONFIG, cfg & !EXTERNAL_MDIO);
    let result = (|| {
        mdio(io, 1, PLL_PAGE_SELECT, Some(PLL_PAGE))?;
        for _ in 0..5 {
            if mdio(io, 1, PLL_FREQUENCY, None)? & 255 != 255 {
                return Ok(());
            }
            let wake = io.read(WUC);
            let ext = io.read(CTRL_EXT);
            io.change(CTRL, 0, PHY_RESET);
            io.write(CTRL_EXT, ext | EXT_PHY_POWER | EXT_SERDES_POWER);
            io.write(WUC, 0);
            let autoload = |value| io.write(AUTOLOAD_BUS, (PLL_WORD << 4) | (value << 16));
            autoload(word | PLL_OVERRIDE);
            let pm = io.pci_read(PMCSR) & !D3;
            io.pci_write(PMCSR, pm | D3);
            io.delay(1500);
            io.pci_write(PMCSR, pm);
            io.delay(10_000);
            autoload(word);
            io.write(WUC, wake);
            io.write(CTRL_EXT, ext);
            io.change(CTRL, PHY_RESET, 0);
        }
        Err("internal PHY PLL did not lock")
    })();
    let restore = mdio(io, 1, PLL_PAGE_SELECT, Some(0));
    io.write(MDIC_CONFIG, cfg);
    result.and(restore.map(|_| ()))
}
