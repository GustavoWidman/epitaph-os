//! What the service manager does when somebody presses Ctrl-Alt-Del, which it
//! hears of as `SIGINT`.

use std::collections::VecDeque;

use crate::config::trigger::TriggerLimit;
use crate::config::EmergencyAction;
use crate::system_conf::SystemConf;
use crate::value::{Usec, SEC};

/// The target that the keys ask for.
pub const TARGET: &str = "ctrl-alt-del.target";

/// Whoever presses them more often than that has no patience for the target.
const LIMIT: TriggerLimit = TriggerLimit {
    interval: 2 * SEC,
    burst: None,
    default_burst: 7,
};

pub struct CtrlAltDel {
    /// `CtrlAltDelBurstAction=`.
    action: EmergencyAction,
    presses: VecDeque<Usec>,
}

impl Default for CtrlAltDel {
    fn default() -> CtrlAltDel {
        CtrlAltDel {
            action: EmergencyAction::RebootForce,
            presses: VecDeque::new(),
        }
    }
}

impl CtrlAltDel {
    /// Takes the action of `system.conf`, and says which are none.
    pub fn configure(&mut self, settings: &SystemConf) -> Vec<String> {
        const KEY: &str = "CtrlAltDelBurstAction";
        let mut problems = Vec::new();
        self.action = EmergencyAction::RebootForce;
        for (path, _, value) in settings.assignments().filter(|(_, key, _)| *key == KEY) {
            match EmergencyAction::parse(value) {
                _ if value.is_empty() => self.action = EmergencyAction::RebootForce,
                Some(action) => self.action = action,
                None => problems.push(format!("{path}: {KEY}={value}: not an action")),
            }
        }
        problems
    }

    /// Takes in that somebody pressed the keys at `now`. Returns what to do to
    /// the system at once, or `None` if it is time for [`TARGET`].
    pub fn press(&mut self, now: Usec) -> Option<EmergencyAction> {
        let is_patient = LIMIT.count(&mut self.presses, now);
        (!is_patient && self.action != EmergencyAction::None).then_some(self.action)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(settings: &str) -> (CtrlAltDel, Vec<String>) {
        let mut keys = CtrlAltDel::default();
        let text = format!("[Manager]\n{settings}");
        let problems = keys.configure(&SystemConf::parse([("system.conf", &*text)]));
        (keys, problems)
    }

    /// What the last of `count` presses in a second does.
    fn pressed(keys: &mut CtrlAltDel, count: u64) -> Option<EmergencyAction> {
        (0..count).fold(None, |_, press| keys.press(SEC + press * SEC / count))
    }

    #[test]
    fn many_presses_at_once_restart_the_machine() {
        let mut keys = CtrlAltDel::default();
        assert_eq!(pressed(&mut keys, 7), None);
        assert_eq!(keys.press(2 * SEC), Some(EmergencyAction::RebootForce));
        assert_eq!(keys.press(3 * SEC), Some(EmergencyAction::RebootForce));
        // They begin anew after two seconds.
        assert_eq!(keys.press(3 * SEC + 1), None);
        // Who presses them now and then gets the target each time.
        let mut keys = CtrlAltDel::default();
        assert!((0..50).all(|press| keys.press(press * SEC / 2).is_none()));
    }

    #[test]
    fn system_conf_says_what_many_presses_do() {
        let (mut keys, problems) = with("CtrlAltDelBurstAction=poweroff-force");
        assert_eq!(pressed(&mut keys, 8), Some(EmergencyAction::PoweroffForce));
        assert!(problems.is_empty());
        let (mut keys, _) = with("CtrlAltDelBurstAction=none");
        assert_eq!(pressed(&mut keys, 50), None);
        let (mut keys, _) = with("CtrlAltDelBurstAction=none\nCtrlAltDelBurstAction=");
        assert_eq!(pressed(&mut keys, 8), Some(EmergencyAction::RebootForce));
        let (mut keys, problems) = with("CtrlAltDelBurstAction=explode");
        assert_eq!(pressed(&mut keys, 8), Some(EmergencyAction::RebootForce));
        assert_eq!(
            problems,
            ["system.conf: CtrlAltDelBurstAction=explode: not an action"]
        );
    }
}
