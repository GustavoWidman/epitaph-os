//! Timers and path units.

use std::collections::VecDeque;
use std::hash::Hasher;

use siphasher::sip::SipHasher24;

use super::{Action, Active, Clock, JobKind, Manager, Request, State, UnitId};
use crate::calendar::Calendar;
use crate::config::trigger::{Base, PathWatch, Timer, Watch};
use crate::config::{Body, Dep, JobMode};
use crate::load::Files;
use crate::value::{Usec, INFINITY, SEC};

/// systemd's timer_get_fixed_delay_hash. PID 1 is the system manager,
/// running as uid 0. The name contributes its bytes without a trailing NUL.
fn fixed_delay_hash(machine: &str, name: &str) -> u64 {
    let mut hash = SipHasher24::new_with_key(&[
        0x51, 0x0a, 0xdb, 0x76, 0x29, 0x51, 0x42, 0xc2, 0x80, 0x35, 0xea, 0xe6, 0x8e, 0x3a, 0x37,
        0xbd,
    ]);
    let id = (machine.len() == 32)
        .then(|| u128::from_str_radix(machine, 16).ok())
        .flatten();
    hash.write(&id.unwrap_or_default().to_be_bytes());
    hash.write_u8(1);
    hash.write_u32(0);
    hash.write(name.as_bytes());
    hash.finish()
}

/// How soon a timer tries again to start a unit that did not begin to start
/// the last time. With `OnUnitActiveSec=0` it would be due at once, over and
/// over, for as long as the unit is over its start limit.
const RETRY: Usec = SEC;

#[derive(Debug, Default)]
pub(super) struct TimerState {
    up: bool,
    failed: bool,
    /// The unit it starts runs.
    running: bool,
    elapsed: bool,
    started: Clock,
    /// What its calendar counts from until it elapses: when it started, or
    /// when the clock was last set if that is earlier.
    since: Usec,
    /// The next times, on each clock.
    pub monotonic: Option<Usec>,
    pub realtime: Option<Usec>,
    /// Calendar search starts at activation until a stamp or an elapse.
    pub last_trigger: Option<Usec>,
    pub last_monotonic: Usec,
    /// The settings that count from one moment and have elapsed. They do so
    /// once until the unit is loaded anew, however often the timer starts.
    spent: Vec<(Base, Usec)>,
    /// The unit has not begun to start since then.
    unanswered: bool,
    waiting_for_stamp: bool,
}

impl TimerState {
    pub fn active(&self) -> Active {
        match (self.up, self.failed) {
            (true, _) => Active::Active,
            (false, true) => Active::Failed,
            (false, false) => Active::Inactive,
        }
    }

    pub fn sub_state(&self) -> &'static str {
        match (self.up, self.failed) {
            (true, _) if self.running => "running",
            (true, _) if self.elapsed => "elapsed",
            (true, _) => "waiting",
            (false, true) => "failed",
            (false, false) => "dead",
        }
    }

    pub fn reset_failed(&mut self) {
        self.failed = false;
    }

    pub fn fail(&mut self) {
        self.up = false;
        self.failed = true;
    }

    /// Its files have been read again.
    pub fn loaded_anew(&mut self) {
        if !self.up || self.elapsed {
            self.spent.clear();
        }
    }

    pub fn calendar_base(&self) -> Usec {
        self.last_trigger.unwrap_or(self.since)
    }

    /// When it is due next, on the monotonic clock.
    pub fn deadline(&self, clock: Clock) -> Option<Usec> {
        if !self.up || self.running {
            return None;
        }
        let realtime = self.realtime.map(|at| {
            clock
                .monotonic
                .saturating_add(at.saturating_sub(clock.realtime))
        });
        self.monotonic.into_iter().chain(realtime).min()
    }
}

#[derive(Debug, Default)]
pub(super) struct PathState {
    up: bool,
    /// Waits to hear that its paths are watched.
    starting: bool,
    /// Why it is down, if it failed.
    pub failed: Option<&'static str>,
    /// Its unit runs. Nobody watches the paths until it ends.
    running: bool,
    /// The starts that count against `TriggerLimitBurst=`.
    triggers: VecDeque<Usec>,
}

impl PathState {
    pub fn active(&self) -> Active {
        match (self.up, self.failed.is_some()) {
            (true, _) => Active::Active,
            (false, true) => Active::Failed,
            (false, false) => Active::Inactive,
        }
    }

    pub fn sub_state(&self) -> &'static str {
        match (self.up, self.failed.is_some()) {
            (true, _) if self.running => "running",
            (true, _) => "waiting",
            (false, true) => "failed",
            (false, false) => "dead",
        }
    }

    pub fn reset_failed(&mut self) {
        self.failed = None;
    }

    pub fn fail(&mut self, result: &'static str) {
        self.up = false;
        self.failed = Some(result);
    }
}

impl<F: Files> Manager<F> {
    fn timer(&self, unit: UnitId) -> &Timer {
        match &self.units[unit].unit.body {
            Body::Timer(timer) => timer,
            _ => unreachable!("{} is no timer", self.units[unit].unit.name),
        }
    }

    fn timer_state(&mut self, unit: UnitId) -> &mut TimerState {
        self.unit_changed(unit);
        match &mut self.units[unit].state {
            State::Timer(state) => state,
            _ => unreachable!("not a timer"),
        }
    }

    pub(super) fn timer_start(&mut self, unit: UnitId) {
        let clock = self.clock;
        let persistent = self.timer(unit).persistent && !self.timer(unit).calendar.is_empty();
        let state = self.timer_state(unit);
        let mut spent = std::mem::take(&mut state.spent);
        spent.retain(|(base, _)| *base != Base::Active);
        *state = TimerState {
            up: true,
            started: clock,
            since: clock.realtime,
            waiting_for_stamp: persistent,
            spent,
            ..TimerState::default()
        };
        if persistent {
            let name = self.name(unit);
            self.actions.push(Action::ReadStamp { unit, name });
        } else {
            self.wait(unit);
        }
        self.changed(unit, Active::Inactive, true);
        self.stop_if_over(unit);
    }

    /// The time a persistent timer last elapsed, from an earlier boot too.
    pub(super) fn timer_stamp(&mut self, unit: UnitId, realtime: Option<Usec>) {
        let now = self.clock.realtime;
        let State::Timer(state) = &mut self.units[unit].state else {
            return;
        };
        if std::mem::take(&mut state.waiting_for_stamp) {
            match realtime {
                Some(last) => state.last_trigger = Some(last.min(now)),
                // From now on there is a time to compare with.
                None => {
                    let name = self.name(unit);
                    self.actions.push(Action::WriteStamp { name });
                }
            }
            self.wait(unit);
            self.stop_if_over(unit);
        }
    }

    pub(super) fn timer_stop(&mut self, unit: UnitId) {
        self.timer_state(unit).up = false;
        self.changed(unit, Active::Active, true);
    }

    /// Calendar timers go by the clocks of the machine's zone.
    pub(super) fn zone_changed(&mut self) {
        if self.loader.refresh_zone() {
            self.set_calendar_timers();
        }
    }

    /// Calendar timers go by the wall clock. What lies in the future since it
    /// was set back counts as now, or the times until then would not come. A
    /// timer that never elapsed has missed nothing for as long as the clock is
    /// behind its start, however far that moves.
    pub(super) fn clock_set(&mut self) {
        let now = self.clock.realtime;
        for unit in self.units.ids() {
            if let State::Timer(state) = &mut self.units[unit].state {
                state.since = state.started.realtime.min(now);
                state.last_trigger = state.last_trigger.map(|last| last.min(now));
            }
        }
        self.set_calendar_timers();
    }

    fn set_calendar_timers(&mut self) {
        for unit in self.units.ids() {
            let is_waiting = |state: &TimerState| {
                state.up && !state.running && !state.waiting_for_stamp && state.realtime.is_some()
            };
            if matches!(&self.units[unit].state, State::Timer(state) if is_waiting(state)) {
                self.set_timer(unit);
            }
        }
    }

    /// When a setting is due by itself, on the monotonic clock, or nothing if
    /// it counts from something that did not happen yet.
    fn monotonic_elapse(
        &self,
        state: &TimerState,
        triggered: Option<UnitId>,
        base: Base,
        span: Usec,
    ) -> Option<Usec> {
        let times = triggered.map_or(Default::default(), |unit| self.units[unit].times);
        let from = match base {
            Base::Boot => 0,
            Base::Startup => self.boot.userspace.monotonic,
            Base::Active => state.started.monotonic,
            Base::UnitActive => times.inactive_exit.monotonic,
            Base::UnitInactive => times.inactive_enter.monotonic,
        };
        if !base.repeats() {
            return from.checked_add(span).filter(|at| *at != INFINITY);
        }
        // A unit that did not start when it was to did not enter or leave
        // any state either.
        let from = Some(from.max(state.last_monotonic)).filter(|from| *from != 0)?;
        let at = from.saturating_add(span);
        let at = match state.unanswered {
            true => at.max(state.last_monotonic.saturating_add(RETRY)),
            false => at,
        };
        Some(at).filter(|at| *at != INFINITY)
    }

    /// When a calendar is due by itself, since the epoch.
    fn calendar_elapse(&self, state: &TimerState, calendar: &Calendar) -> Option<Usec> {
        let after = (state.calendar_base() / SEC) as i64;
        let at = calendar.next(after, self.zone())? as Usec * SEC;
        // A persistent timer catching up on a missed event spreads the
        // starts from manager startup, even if the event is days overdue.
        if state.last_monotonic < self.boot.userspace.monotonic {
            let up = self.clock.monotonic - self.boot.userspace.monotonic;
            return Some(at.max(self.clock.realtime.saturating_sub(up)));
        }
        Some(at)
    }

    /// Each `On*Sec=` of a timer with its span and when it is due, which is 0
    /// for one that waits for something else. The last one set comes first,
    /// as in systemd.
    pub(super) fn monotonic_timers(&self, unit: UnitId) -> Vec<(Base, Usec, Usec)> {
        let State::Timer(state) = &self.units[unit].state else {
            return Vec::new();
        };
        let triggered = self.related(unit, &[Dep::Triggers]).first().copied();
        let all = self.timer(unit).monotonic.iter().rev();
        all.map(|&(base, span)| {
            let at = (state.up).then(|| self.monotonic_elapse(state, triggered, base, span));
            (base, span, at.flatten().unwrap_or(0))
        })
        .collect()
    }

    /// The same of each `OnCalendar=`, in its normal form.
    pub(super) fn calendar_timers(&self, unit: UnitId) -> Vec<(String, Usec)> {
        let State::Timer(state) = &self.units[unit].state else {
            return Vec::new();
        };
        let all = self.timer(unit).calendar.iter().rev();
        all.map(|calendar| {
            let at = (state.up).then(|| self.calendar_elapse(state, calendar));
            (calendar.text(self.zone()), at.flatten().unwrap_or(0))
        })
        .collect()
    }

    /// Why a timer failed, in systemd's words.
    pub(super) fn timer_result(&self, unit: UnitId) -> &'static str {
        let entry = &self.units[unit];
        match &entry.state {
            State::Timer(state) if !state.failed => "success",
            _ if entry.limited => "start-limit-hit",
            _ => "resources",
        }
    }

    /// Has a timer or path that waits do so for what its changed files say.
    pub(super) fn wait_anew(&mut self, unit: UnitId) {
        match &mut self.units[unit].state {
            State::Timer(state) if state.up && !state.running && !state.waiting_for_stamp => {
                self.wait(unit);
            }
            State::Path(state) if state.up && !state.running => {
                let paths = self.path(unit).watches.clone();
                self.actions.push(Action::WatchPaths { unit, paths });
            }
            _ => {}
        }
    }

    /// Has a timer wait for what comes next. Once it has elapsed, a setting
    /// that counts from one moment and lies in the past is over.
    fn wait(&mut self, unit: UnitId) {
        let now = self.clock.monotonic;
        let State::Timer(state) = &self.units[unit].state else {
            return;
        };
        if state.last_trigger.is_some() {
            let is_over = |setting: &&(Base, Usec)| {
                let &(base, span) = *setting;
                let at = self.monotonic_elapse(state, None, base, span);
                !base.repeats()
                    && !state.spent.contains(setting)
                    && at.is_some_and(|at| at <= state.last_monotonic || at < now)
            };
            let over = self.timer(unit).monotonic.iter().filter(is_over);
            let over: Vec<_> = over.copied().collect();
            self.timer_state(unit).spent.extend(over);
        }
        self.set_timer(unit);
    }

    /// Stops a timer that waits for nothing more, if it is not to remain.
    fn stop_if_over(&mut self, unit: UnitId) {
        let timer = self.timer(unit);
        let repeats = timer.monotonic.iter().any(|(base, _)| base.repeats());
        let remains = timer.remain_after_elapse || repeats;
        if self.timer_state(unit).elapsed && !remains {
            self.timer_stop(unit);
        }
    }

    /// Works out when the timer is due next.
    fn set_timer(&mut self, unit: UnitId) {
        let timer = self.timer(unit);
        let triggered = self.related(unit, &[Dep::Triggers]).first().copied();
        let State::Timer(state) = &self.units[unit].state else {
            return;
        };
        let up = triggered.is_some_and(|unit| !self.active(unit).is_down());
        let monotonic = timer
            .monotonic
            .iter()
            .filter(|(base, _)| !(up && *base == Base::UnitActive))
            .filter(|setting| !state.spent.contains(setting))
            .filter_map(|(base, span)| self.monotonic_elapse(state, triggered, *base, *span))
            .min();
        let after = state.calendar_base() / SEC;
        let realtime = timer
            .calendar
            .iter()
            .filter_map(|calendar| self.calendar_elapse(state, calendar))
            .min();
        let delay = match timer.random_delay {
            0 => 0,
            most if timer.fixed_random_delay => {
                fixed_delay_hash(
                    &self.loader.host().machine_id,
                    self.units[unit].unit.name.as_str(),
                ) % most
            }
            most => {
                let hash = unit as u64 ^ self.seed ^ after;
                hash.wrapping_mul(0x9e37_79b9_7f4a_7c15) % most
            }
        };
        let elapsed = monotonic.is_none() && realtime.is_none();
        let state = self.timer_state(unit);
        state.monotonic = monotonic.map(|at| at.checked_add(delay).unwrap_or(INFINITY - 1));
        state.realtime = realtime.map(|at| at.checked_add(delay).unwrap_or(INFINITY - 1));
        state.elapsed = elapsed;
        state.running = up;
    }

    /// Whether a timer or path is about to be stopped. It starts nothing then,
    /// as that could undo the stop of its unit, which comes first.
    fn is_to_stop(&self, unit: UnitId) -> bool {
        self.units[unit]
            .job
            .is_some_and(|job| self.jobs[&job].kind == JobKind::Stop)
    }

    /// Starts `triggered` for `unit`. A service is told of it and of `details`
    /// in its environment. Of several units that start it the first counts.
    fn trigger<const N: usize>(
        &mut self,
        unit: UnitId,
        triggered: UnitId,
        details: [(&str, String); N],
    ) -> bool {
        if !self.enqueue(triggered, Request::Start, JobMode::Replace) {
            return false;
        }
        let name = self.name_of(unit).to_string();
        let job = self.units[triggered].job;
        if let Some(job) = job.and_then(|job| self.jobs.get_mut(&job)) {
            job.trigger.get_or_insert_with(|| {
                [("TRIGGER_UNIT", name)]
                    .into_iter()
                    .chain(details)
                    .map(|(name, value)| (name.to_string(), value))
                    .collect()
            });
        }
        true
    }

    pub(super) fn timer_elapsed(&mut self, unit: UnitId) {
        let clock = self.clock;
        let persistent = self.timer(unit).persistent;
        let is_to_stop = self.is_to_stop(unit);
        let state = self.timer_state(unit);
        state.monotonic = None;
        state.realtime = None;
        if is_to_stop {
            return;
        }
        state.last_trigger = Some(clock.realtime);
        state.last_monotonic = clock.monotonic;
        state.unanswered = true;
        state.running = true;
        if persistent {
            let name = self.name(unit);
            self.actions.push(Action::WriteStamp { name });
        }
        let Some(&triggered) = self.related(unit, &[Dep::Triggers]).first() else {
            return;
        };
        let of_timer = [
            ("TRIGGER_TIMER_REALTIME_USEC", clock.realtime.to_string()),
            ("TRIGGER_TIMER_MONOTONIC_USEC", clock.monotonic.to_string()),
        ];
        if !self.trigger(unit, triggered, of_timer) {
            let state = self.timer_state(unit);
            state.fail();
            self.changed(unit, Active::Active, true);
        }
    }

    pub(super) fn timer_unit_changed(&mut self, unit: UnitId, triggered: UnitId) {
        let down = self.active(triggered).is_down();
        let state = self.timer_state(unit);
        state.unanswered &= down;
        if !state.up || state.waiting_for_stamp {
            return;
        }
        if down {
            self.wait(unit);
            self.stop_if_over(unit);
        }
    }

    // Paths.

    fn path(&self, unit: UnitId) -> &PathWatch {
        match &self.units[unit].unit.body {
            Body::Path(path) => path,
            _ => unreachable!("{} is no path", self.units[unit].unit.name),
        }
    }

    fn path_state(&mut self, unit: UnitId) -> &mut PathState {
        self.unit_changed(unit);
        match &mut self.units[unit].state {
            State::Path(state) => state,
            _ => unreachable!("not a path"),
        }
    }

    pub(super) fn path_start(&mut self, unit: UnitId) {
        let path = self.path(unit);
        let paths = path.watches.clone();
        if path.make_directory {
            let mode = path.directory_mode;
            for (watch, path) in &paths {
                if !matches!(watch, Watch::Exists | Watch::ExistsGlob) {
                    let path = path.clone();
                    self.actions.push(Action::MakeDirectory { path, mode });
                }
            }
        }
        *self.path_state(unit) = PathState {
            starting: true,
            ..PathState::default()
        };
        self.actions.push(Action::WatchPaths { unit, paths });
    }

    pub(super) fn path_stop(&mut self, unit: UnitId) {
        self.path_state(unit).up = false;
        self.actions.push(Action::UnwatchPaths { unit });
        self.changed(unit, Active::Active, true);
    }

    /// `path` is one that the unit starts another for.
    pub(super) fn path_changed(&mut self, unit: UnitId, path: Option<String>) {
        let state = self.path_state(unit);
        if std::mem::take(&mut state.starting) {
            state.up = true;
            self.changed(unit, Active::Inactive, true);
        }
        let state = self.path_state(unit);
        if !state.up || state.running {
            return;
        }
        let triggered = self.related(unit, &[Dep::Triggers]).first().copied();
        if triggered.is_some_and(|unit| !self.has_ended(unit)) {
            self.path_rests(unit);
        } else if let Some(path) = path {
            self.trigger_path(unit, path);
        }
    }

    /// Whether a unit no longer does what a path started it for.
    fn has_ended(&self, unit: UnitId) -> bool {
        let state = self.active(unit);
        state.is_down() || state == Active::Deactivating
    }

    /// Watches nothing while the unit runs, which may change the paths itself.
    fn path_rests(&mut self, unit: UnitId) {
        self.path_state(unit).running = true;
        self.actions.push(Action::UnwatchPaths { unit });
    }

    fn trigger_path(&mut self, unit: UnitId, path: String) {
        if self.is_to_stop(unit) {
            return;
        }
        let Some(&triggered) = self.related(unit, &[Dep::Triggers]).first() else {
            return;
        };
        let now = self.clock.monotonic;
        let limit = self.path(unit).trigger_limit;
        if !limit.count(&mut self.path_state(unit).triggers, now) {
            self.log_unit(unit, 4, "Trigger limit hit, refusing further activation.");
            self.path_failed(unit, "trigger-limit-hit");
            return;
        }
        self.path_rests(unit);
        let of_path = [("TRIGGER_PATH", path)];
        if !self.trigger(unit, triggered, of_path) {
            self.path_failed(unit, "resources");
        }
    }

    /// The paths of a unit cannot be watched.
    pub(super) fn path_unwatched(&mut self, unit: UnitId, problem: &str) {
        self.log_unit(unit, 3, format!("cannot watch its paths: {problem}"));
        let before = self.active(unit);
        self.path_state(unit).starting = false;
        self.path_state(unit).fail("resources");
        self.changed(unit, before, true);
    }

    fn path_failed(&mut self, unit: UnitId, result: &'static str) {
        self.path_state(unit).fail(result);
        self.actions.push(Action::UnwatchPaths { unit });
        self.changed(unit, Active::Active, true);
    }

    pub(super) fn path_unit_changed(&mut self, unit: UnitId, triggered: UnitId) {
        let has_ended = self.has_ended(triggered);
        let gave_up = self.active(triggered).is_down() && self.units[triggered].limited;
        if !self.path_state(unit).up {
            return;
        }
        if gave_up {
            self.log_unit(
                unit,
                3,
                "its unit was started too often, refusing to watch on",
            );
            self.path_failed(unit, "unit-start-limit-hit");
            return;
        }
        // Its job says when it ends whether the unit came up.
        if has_ended && self.units[triggered].job.is_some() {
            return;
        }
        let state = self.path_state(unit);
        if has_ended && state.running {
            state.running = false;
            // The answer tells whether a path is there that it waits for. What
            // changed meanwhile starts nothing.
            let paths = self.path(unit).watches.clone();
            self.actions.push(Action::WatchPaths { unit, paths });
        } else if !has_ended && !state.running {
            self.path_rests(unit);
        }
    }
}
