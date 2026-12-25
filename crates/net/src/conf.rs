//! The settings every interface has of each family, `net.ipv4.conf` and
//! `net.ipv6.conf`: those of the interface, those of a new one, `default`,
//! and those of all of them, `all`, which say what a setting means together.

use core::marker::PhantomData;

/// The settings of one family: a number for each, and which of them somebody
/// set, rather than `default`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Values<S, const N: usize> {
    values: [i32; N],
    chosen: u64,
    of: PhantomData<S>,
}

impl<S, const N: usize> Values<S, N> {
    fn at(&self, setting: usize) -> i32 {
        self.values[setting]
    }

    fn choose(&mut self, setting: usize, value: i32) {
        self.values[setting] = value;
        self.chosen |= 1 << setting;
    }

    /// Takes a `default` written after the interface was made.
    fn inherit(&mut self, setting: usize, value: i32) {
        if self.chosen & 1 << setting == 0 {
            self.values[setting] = value;
        }
    }

    /// Whether somebody set `setting`.
    pub fn is_chosen(&self, setting: usize) -> bool {
        self.chosen & 1 << setting != 0
    }

    /// Keeps the numbers there are whatever `default` becomes, as Linux does
    /// for an interface that gets an IPv4 address.
    pub fn settle(&mut self) {
        self.chosen = (1 << N) - 1;
    }

    /// All numbers, in the order of the settings, and a bit for each that
    /// somebody set.
    pub fn parts(&self) -> ([i32; N], u64) {
        (self.values, self.chosen)
    }

    pub fn from_parts(values: [i32; N], chosen: u64) -> Self {
        Values {
            values,
            chosen,
            of: PhantomData,
        }
    }

    /// The same numbers for an interface that nobody set anything of.
    fn fresh(&self) -> Values<S, N> {
        Values {
            values: self.values,
            chosen: 0,
            of: PhantomData,
        }
    }
}

macro_rules! settings {
    ($(#[$meta:meta])* $name:ident { $($(#[$doc:meta])* $setting:ident = $text:literal,)* }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name {
            $($(#[$doc])* $setting,)*
        }

        impl $name {
            pub const ALL: &'static [$name] = &[$($name::$setting,)*];

            /// The name of its file.
            pub fn name(self) -> &'static str {
                match self {
                    $($name::$setting => $text,)*
                }
            }

            pub fn named(name: &[u8]) -> Option<$name> {
                Self::ALL.iter().copied().find(|s| s.name().as_bytes() == name)
            }
        }
    };
}

settings! {
    /// The IPv4 settings. Those from `PromoteSecondaries` on are kept and
    /// shown, and change nothing.
    V4 {
        Forwarding = "forwarding",
        /// Whether a packet has to come by the interface its source is
        /// reached through: 1, or by any: 2.
        RpFilter = "rp_filter",
        SendRedirects = "send_redirects",
        AcceptRedirects = "accept_redirects",
        SecureRedirects = "secure_redirects",
        SharedMedia = "shared_media",
        /// Packets with a source route are dropped, whatever it says.
        AcceptSourceRoute = "accept_source_route",
        SrcValidMark = "src_valid_mark",
        LogMartians = "log_martians",
        RouteLocalnet = "route_localnet",
        AcceptLocal = "accept_local",
        ProxyArp = "proxy_arp",
        PromoteSecondaries = "promote_secondaries",
        ArpAccept = "arp_accept",
        ArpAnnounce = "arp_announce",
        ArpFilter = "arp_filter",
        ArpIgnore = "arp_ignore",
        ArpNotify = "arp_notify",
        IgnoreRoutesWithLinkdown = "ignore_routes_with_linkdown",
    }
}

settings! {
    /// The IPv6 settings.
    V6 {
        Forwarding = "forwarding",
        AcceptRa = "accept_ra",
        AcceptRaDefrtr = "accept_ra_defrtr",
        AcceptRaPinfo = "accept_ra_pinfo",
        AcceptRedirects = "accept_redirects",
        Autoconf = "autoconf",
        DisableIpv6 = "disable_ipv6",
        RouterSolicitations = "router_solicitations",
        /// EUI-64, none, stable privacy, or a random stable secret.
        AddrGenMode = "addr_gen_mode",
        ProxyNdp = "proxy_ndp",
        AcceptDad = "accept_dad",
        EnhancedDad = "enhanced_dad",
        OptimisticDad = "optimistic_dad",
        UseOptimistic = "use_optimistic",
        HopLimit = "hop_limit",
        Mtu = "mtu",
        DadTransmits = "dad_transmits",
        AcceptRaMtu = "accept_ra_mtu",
        AcceptRaRtrPref = "accept_ra_rtr_pref",
        AcceptSourceRoute = "accept_source_route",
        KeepAddrOnDown = "keep_addr_on_down",
        UseTempaddr = "use_tempaddr",
        TempValidLft = "temp_valid_lft",
        TempPreferredLft = "temp_prefered_lft",
        RegenMaxRetry = "regen_max_retry",
        RegenMinAdvance = "regen_min_advance",
        MaxDesyncFactor = "max_desync_factor",
        MaxAddresses = "max_addresses",
    }
}

pub type Values4 = Values<V4, { V4::ALL.len() }>;
pub const MAX_ADVERTISED_ADDRESSES: usize = 16;
pub type Values6 = Values<V6, { V6::ALL.len() }>;

impl Values4 {
    /// Linux's `ipv4_devconf_dflt`.
    const DEFAULT: Values4 = {
        let mut values = [0; V4::ALL.len()];
        values[V4::SendRedirects as usize] = 1;
        values[V4::AcceptRedirects as usize] = 1;
        values[V4::SecureRedirects as usize] = 1;
        values[V4::SharedMedia as usize] = 1;
        values[V4::AcceptSourceRoute as usize] = 1;
        Values {
            values,
            chosen: 0,
            of: PhantomData,
        }
    };

    pub fn get(&self, setting: V4) -> i32 {
        self.at(setting as usize)
    }

    pub fn forwards(&self) -> bool {
        self.get(V4::Forwarding) != 0
    }
}

impl Values6 {
    const DEFAULT: Values6 = {
        let mut values = [0; V6::ALL.len()];
        values[V6::TempValidLft as usize] = 2 * 86400;
        values[V6::TempPreferredLft as usize] = 86400;
        values[V6::RegenMaxRetry as usize] = 3;
        values[V6::RegenMinAdvance as usize] = 2;
        values[V6::MaxDesyncFactor as usize] = 600;
        values[V6::MaxAddresses as usize] = MAX_ADVERTISED_ADDRESSES as i32;
        values[V6::HopLimit as usize] = 64;
        values[V6::Mtu as usize] = 1280;
        values[V6::AcceptRa as usize] = 1;
        values[V6::AcceptRaDefrtr as usize] = 1;
        values[V6::AcceptRaPinfo as usize] = 1;
        values[V6::AcceptRedirects as usize] = 1;
        values[V6::Autoconf as usize] = 1;
        values[V6::RouterSolicitations as usize] = -1;
        values[V6::AcceptDad as usize] = 1;
        values[V6::EnhancedDad as usize] = 1;
        values[V6::DadTransmits as usize] = 1;
        values[V6::AcceptRaMtu as usize] = 1;
        values[V6::AcceptRaRtrPref as usize] = 1;
        Values {
            values,
            chosen: 0,
            of: PhantomData,
        }
    };

    pub fn get(&self, setting: V6) -> i32 {
        self.at(setting as usize)
    }

    pub fn set(&mut self, setting: V6, value: i32) {
        self.choose(setting as usize, value);
    }

    pub fn disabled(&self) -> bool {
        self.get(V6::DisableIpv6) != 0
    }

    /// Whether the interface takes what routers advertise: 2 for a machine
    /// that forwards and still listens to them.
    pub fn hears_routers(&self) -> bool {
        match self.get(V6::AcceptRa) {
            0 => false,
            2 => true,
            _ => self.get(V6::Forwarding) == 0,
        }
    }
}

/// Whose setting is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Whose {
    All,
    Default,
    Interface(u32),
}

/// What a family has beside the settings of each interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shared<T> {
    pub all: T,
    pub default: T,
}

impl Default for Shared<Values4> {
    fn default() -> Self {
        let default = Values4::DEFAULT;
        let mut all = default;
        all.values[V4::AcceptSourceRoute as usize] = 0;
        Shared { all, default }
    }
}

impl Default for Shared<Values6> {
    fn default() -> Self {
        let mut all = Values6::DEFAULT;
        all.values[V6::AcceptDad as usize] = 0;
        Shared {
            all,
            default: Values6::DEFAULT,
        }
    }
}

impl Shared<Values4> {
    /// The settings of a new interface.
    pub fn of_new(&self) -> Values4 {
        self.default.fresh()
    }

    /// Whether setting `setting` is on for an interface with `own` settings:
    /// for some when `all` or the interface has it, for others when both do.
    pub fn on(&self, own: &Values4, setting: V4) -> bool {
        let (all, own_value) = (self.all.get(setting) != 0, own.get(setting) != 0);
        match setting {
            V4::Forwarding | V4::ArpAccept => own_value,
            V4::AcceptSourceRoute => all && own_value,
            V4::AcceptRedirects if own.forwards() => all && own_value,
            _ => all || own_value,
        }
    }

    /// The stricter of the two.
    pub fn rp_filter(&self, own: &Values4) -> i32 {
        self.all.get(V4::RpFilter).max(own.get(V4::RpFilter))
    }

    /// Writes a setting, with what Linux does to the others: `links` are the
    /// settings of the interfaces with their indexes.
    pub fn write<'a>(
        &mut self,
        whose: Whose,
        setting: V4,
        value: i32,
        links: impl Iterator<Item = (u32, &'a mut Values4)>,
    ) {
        let at = setting as usize;
        match whose {
            Whose::All if setting == V4::Forwarding => self.forward_all(value, links),
            Whose::All => self.all.choose(at, value),
            Whose::Default => {
                self.default.choose(at, value);
                if setting != V4::Forwarding {
                    links.for_each(|(_, own)| own.inherit(at, value));
                }
            }
            Whose::Interface(index) => {
                for (_, own) in links.filter(|(i, _)| *i == index) {
                    own.choose(at, value);
                }
            }
        }
    }

    /// `net.ipv4.ip_forward`: every interface forwards or none, also those
    /// to come, and a router is told nothing by others.
    fn forward_all<'a>(&mut self, value: i32, links: impl Iterator<Item = (u32, &'a mut Values4)>) {
        if self.all.get(V4::Forwarding) == value {
            return;
        }
        self.all.choose(V4::Forwarding as usize, value);
        self.all
            .choose(V4::AcceptRedirects as usize, i32::from(value == 0));
        self.default.choose(V4::Forwarding as usize, value);
        links.for_each(|(_, own)| own.choose(V4::Forwarding as usize, value));
    }
}

impl Shared<Values6> {
    pub fn of_new(&self) -> Values6 {
        self.default.fresh()
    }

    /// Writes a setting. Of most, only the one written changes: an
    /// interface has the setting it was made with.
    pub fn write<'a>(
        &mut self,
        whose: Whose,
        setting: V6,
        value: i32,
        links: impl Iterator<Item = (u32, &'a mut Values6)>,
    ) {
        let at = setting as usize;
        let everywhere = matches!(setting, V6::Forwarding | V6::DisableIpv6 | V6::AddrGenMode);
        match whose {
            Whose::All => {
                self.all.choose(at, value);
                if everywhere {
                    self.default.choose(at, value);
                    links.for_each(|(_, own)| own.choose(at, value));
                }
            }
            Whose::Default => self.default.choose(at, value),
            Whose::Interface(index) => {
                for (_, own) in links.filter(|(i, _)| *i == index) {
                    own.choose(at, value);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn each(links: &mut [Values4]) -> impl Iterator<Item = (u32, &mut Values4)> {
        (1..).zip(links.iter_mut())
    }

    #[test]
    fn names() {
        assert_eq!(V4::named(b"rp_filter"), Some(V4::RpFilter));
        assert_eq!(V6::named(b"rp_filter"), None);
        for (at, setting) in V6::ALL.iter().enumerate() {
            assert_eq!(*setting as usize, at);
        }
    }

    /// The next kernel takes the numbers of the last one in this order, so
    /// another order needs another version of the sections with them.
    #[test]
    fn the_order_stays() {
        let v4 = V4::ALL.iter().map(|setting| setting.name());
        let v6 = V6::ALL.iter().map(|setting| setting.name());
        assert!(v4.eq([
            "forwarding",
            "rp_filter",
            "send_redirects",
            "accept_redirects",
            "secure_redirects",
            "shared_media",
            "accept_source_route",
            "src_valid_mark",
            "log_martians",
            "route_localnet",
            "accept_local",
            "proxy_arp",
            "promote_secondaries",
            "arp_accept",
            "arp_announce",
            "arp_filter",
            "arp_ignore",
            "arp_notify",
            "ignore_routes_with_linkdown",
        ]));
        assert!(v6.eq([
            "forwarding",
            "accept_ra",
            "accept_ra_defrtr",
            "accept_ra_pinfo",
            "accept_redirects",
            "autoconf",
            "disable_ipv6",
            "router_solicitations",
            "addr_gen_mode",
            "proxy_ndp",
            "accept_dad",
            "enhanced_dad",
            "optimistic_dad",
            "use_optimistic",
            "hop_limit",
            "mtu",
            "dad_transmits",
            "accept_ra_mtu",
            "accept_ra_rtr_pref",
            "accept_source_route",
            "keep_addr_on_down",
            "use_tempaddr",
            "temp_valid_lft",
            "temp_prefered_lft",
            "regen_max_retry",
            "regen_min_advance",
            "max_desync_factor",
            "max_addresses",
        ]));
    }

    #[test]
    fn parts_make_the_same_settings() {
        let mut shared = Shared::<Values4>::default();
        shared.write(Whose::Default, V4::RpFilter, 2, [].into_iter());
        let (values, chosen) = shared.default.parts();
        assert_eq!(chosen, 1 << V4::RpFilter as u32);
        assert_eq!(Values4::from_parts(values, chosen), shared.default);
    }

    #[test]
    fn forwarding_turns_on_everywhere() {
        let mut shared = Shared::<Values4>::default();
        let mut links = [shared.of_new(), shared.of_new()];
        assert!(shared.on(&links[0], V4::AcceptRedirects));
        shared.write(Whose::All, V4::Forwarding, 1, each(&mut links));
        assert!(links.iter().all(Values4::forwards));
        assert!(shared.of_new().forwards());
        // A router takes no redirects, though each interface would.
        assert_eq!(shared.all.get(V4::AcceptRedirects), 0);
        assert_eq!(links[0].get(V4::AcceptRedirects), 1);
        assert!(!shared.on(&links[0], V4::AcceptRedirects));
        // One interface that stops takes them again.
        shared.write(Whose::Interface(1), V4::Forwarding, 0, each(&mut links));
        assert!(!links[0].forwards() && links[1].forwards());
        assert_eq!(shared.all.get(V4::Forwarding), 1);
        assert!(shared.on(&links[0], V4::AcceptRedirects));
        // What is so already changes nothing.
        shared.write(Whose::All, V4::Forwarding, 1, each(&mut links));
        assert!(!links[0].forwards());
        shared.write(Whose::Default, V4::Forwarding, 0, each(&mut links));
        assert!(links[1].forwards() && !shared.of_new().forwards());
    }

    #[test]
    fn a_default_reaches_who_chose_nothing() {
        let mut shared = Shared::<Values4>::default();
        let mut links = [shared.of_new(), shared.of_new()];
        shared.write(Whose::Interface(2), V4::RpFilter, 2, each(&mut links));
        shared.write(Whose::Default, V4::RpFilter, 1, each(&mut links));
        assert_eq!(links.map(|own| own.get(V4::RpFilter)), [1, 2]);
        assert_eq!(shared.rp_filter(&links[0]), 1);
        shared.write(Whose::All, V4::RpFilter, 2, each(&mut links));
        assert_eq!(links[0].get(V4::RpFilter), 1);
        assert_eq!(shared.rp_filter(&links[0]), 2);
        links[0].settle();
        shared.write(Whose::Default, V4::RpFilter, 0, each(&mut links));
        assert_eq!(links[0].get(V4::RpFilter), 1);
    }

    #[test]
    fn both_have_to_allow_a_source_route() {
        let shared = Shared::<Values4>::default();
        let own = shared.of_new();
        assert_eq!(own.get(V4::AcceptSourceRoute), 1);
        assert!(!shared.on(&own, V4::AcceptSourceRoute));
        assert!(shared.on(&own, V4::SendRedirects));
        assert!(!shared.on(&own, V4::LogMartians));
    }

    #[test]
    fn ipv6_goes_everywhere_at_once() {
        let mut shared = Shared::<Values6>::default();
        let mut links = [shared.of_new(), shared.of_new()];
        fn each(links: &mut [Values6]) -> impl Iterator<Item = (u32, &mut Values6)> {
            (1..).zip(links.iter_mut())
        }
        shared.write(Whose::Interface(1), V6::AcceptRa, 2, each(&mut links));
        shared.write(Whose::All, V6::Forwarding, 1, each(&mut links));
        assert!(links[0].hears_routers() && !links[1].hears_routers());
        shared.write(Whose::All, V6::DisableIpv6, 1, each(&mut links));
        assert!(links.iter().all(Values6::disabled) && shared.of_new().disabled());
        shared.write(Whose::Default, V6::DisableIpv6, 0, each(&mut links));
        assert!(links[0].disabled() && !shared.of_new().disabled());
        shared.write(Whose::All, V6::AcceptRa, 0, each(&mut links));
        assert_eq!(links[1].get(V6::AcceptRa), 1);
    }
}
