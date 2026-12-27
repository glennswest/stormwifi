//! Which network and which access point: decisions without a card.

use crate::api::{quality, Name, Network, Networks};
use crate::ie::{security, Security};
use crate::nl80211::{channel, Bss};
use crate::store::Known;
use crate::Mac;
use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

/// Another access point has to be this much stronger, in dB.
const BETTER: i32 = 8;

pub fn kind(bss: &Bss) -> Security {
    security(bss.capability, &bss.elements)
}

/// Whether the network in the air is the one that is stored. One that had a password is
/// not joined without one, and one that had WPA3 alone is not joined with WPA2.
pub fn fits(stored: Security, air: Security) -> bool {
    if stored == Security::Open || air == Security::Open {
        return stored == air;
    }
    air.takes_password() && !(stored == Security::Wpa3 && air == Security::Wpa2)
}

/// Things that failed and are left alone for a while, longer each time.
#[derive(Debug, Default)]
pub struct Penalties<K>(HashMap<K, (u32, Instant)>);

impl<K: Eq + Hash> Penalties<K> {
    pub fn add(&mut self, key: K, first: Duration, most: Duration, now: Instant) {
        let entry = self.0.entry(key).or_insert((0, now));
        let wait = first.saturating_mul(1 << entry.0.min(10)).min(most);
        *entry = (entry.0 + 1, now + wait);
    }

    pub fn holds(&self, key: &K, now: Instant) -> bool {
        self.0.get(key).is_some_and(|entry| entry.1 > now)
    }

    pub fn remove(&mut self, key: &K) {
        self.0.remove(key);
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }
}

/// The access point to join by itself: by priority, then last use, then signal.
pub fn automatic<'a>(
    known: &'a [Known],
    air: &'a [Bss],
    held: impl Fn(&Known, &Bss) -> bool,
) -> Option<(&'a Known, &'a Bss)> {
    known
        .iter()
        .filter(|known| known.autoconnect)
        .flat_map(|known| air.iter().map(move |bss| (known, bss)))
        .filter(|(known, bss)| {
            known.ssid() == bss.ssid && fits(known.security, kind(bss)) && !held(known, bss)
        })
        .max_by_key(|(known, bss)| (known.priority, known.last_used, bss.signal))
}

/// The access point of the same network to change to, if one is much better.
pub fn roam<'a>(
    air: &'a [Bss],
    ssid: &[u8],
    stored: Security,
    current: &Mac,
    signal: i32,
    held: impl Fn(&Bss) -> bool,
) -> Option<&'a Bss> {
    air.iter()
        .filter(|bss| {
            bss.ssid == ssid && bss.bssid != *current && fits(stored, kind(bss)) && !held(bss)
        })
        .max_by_key(|bss| bss.signal)
        .filter(|bss| bss.signal >= signal + BETTER)
}

/// What a person chooses from: a line for each name and kind of security.
pub fn networks(
    air: &[Bss],
    known: &[Known],
    current: Option<&Mac>,
    age: Option<Duration>,
) -> Networks {
    let mut networks: Vec<Network> = Vec::new();
    let mut hidden = 0;
    let mut air: Vec<&Bss> = air.iter().collect();
    air.sort_by_key(|bss| std::cmp::Reverse(bss.signal));
    for bss in air {
        if bss.ssid.is_empty() {
            hidden += 1;
            continue;
        }
        let (name, security) = (Name::of(&bss.ssid), kind(bss));
        let connected = current == Some(&bss.bssid);
        if let Some(network) = networks
            .iter_mut()
            .find(|network| network.name == name && network.security == security)
        {
            network.access_points += 1;
            network.connected |= connected;
            continue;
        }
        let (channel, band) = channel(bss.frequency);
        networks.push(Network {
            known: known
                .iter()
                .any(|known| known.ssid() == bss.ssid && fits(known.security, security)),
            name,
            security,
            supported: security.supported(),
            connected,
            access_points: 1,
            bssid: crate::mac_text(&bss.bssid),
            signal_dbm: bss.signal,
            quality: quality(bss.signal),
            frequency_mhz: bss.frequency,
            channel,
            band: band.to_string(),
        });
    }
    Networks {
        age_ms: age.map(|age| age.as_millis() as u64),
        networks,
        hidden,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ie::tests::rsn_of;
    use crate::ie::{AKM_PSK, AKM_SAE, CIPHER_CCMP_128};
    use crate::store::tests::known;

    fn bss(number: u8, ssid: &str, security: Security, signal: i32) -> Bss {
        let akms: &[u32] = match security {
            Security::Wpa2 => &[AKM_PSK],
            Security::Wpa3 => &[AKM_SAE],
            _ => &[],
        };
        let elements = if akms.is_empty() {
            Vec::new()
        } else {
            rsn_of(&[CIPHER_CCMP_128], akms, 0)
        };
        Bss {
            bssid: [2, 0, 0, 0, number, 0],
            ssid: ssid.into(),
            frequency: 2412,
            signal,
            capability: 0,
            elements,
            hidden: false,
            age_ms: 0,
        }
    }

    #[test]
    fn a_network_does_not_get_weaker() {
        use Security::{Enterprise, Open, Wpa2, Wpa2Wpa3, Wpa3};
        for (stored, air) in [
            (Open, Open),
            (Wpa2, Wpa2),
            (Wpa2, Wpa3),
            (Wpa2Wpa3, Wpa2),
            (Wpa3, Wpa2Wpa3),
        ] {
            assert!(fits(stored, air), "{stored} {air}");
        }
        for (stored, air) in [
            (Open, Wpa2),
            (Wpa2, Open),
            (Wpa3, Open),
            (Wpa3, Wpa2),
            (Wpa2, Enterprise),
        ] {
            assert!(!fits(stored, air), "{stored} {air}");
        }
    }

    #[test]
    fn priority_then_last_use_then_signal() {
        let air = [
            bss(1, "cafe", Security::Open, -30),
            bss(2, "home", Security::Wpa2, -80),
            bss(3, "home", Security::Wpa2, -60),
            bss(4, "home", Security::Open, -20),
            bss(5, "work", Security::Wpa3, -70),
        ];
        let mut stored = vec![
            known("cafe", Security::Open, 0, 1),
            known("home", Security::Wpa2, 0, 2),
            known("work", Security::Wpa3, 0, 1),
        ];
        let best = |stored: &[Known], held: &dyn Fn(&Bss) -> bool| {
            automatic(stored, &air, |_, bss| held(bss)).map(|(_, bss)| bss.bssid[4])
        };
        assert_eq!(best(&stored, &|_| false), Some(3));
        assert_eq!(best(&stored, &|bss| bss.bssid[4] == 3), Some(2));
        stored[2].priority = 1;
        assert_eq!(best(&stored, &|_| false), Some(5));
        stored[2].autoconnect = false;
        stored[1].autoconnect = false;
        assert_eq!(best(&stored, &|_| false), Some(1));
        assert_eq!(best(&[], &|_| false), None);
    }

    #[test]
    fn roaming_needs_a_much_better_one() {
        let air = [
            bss(1, "home", Security::Wpa2, -75),
            bss(2, "home", Security::Wpa2, -68),
            bss(3, "home", Security::Open, -20),
        ];
        let to = |signal| {
            roam(&air, b"home", Security::Wpa2, &air[0].bssid, signal, |_| {
                false
            })
            .map(|bss| bss.bssid[4])
        };
        assert_eq!(to(-75), None);
        assert_eq!(to(-76), Some(2));
    }

    #[test]
    fn a_line_for_each_network() {
        let air = [
            bss(1, "home", Security::Wpa2, -70),
            bss(2, "home", Security::Wpa2, -50),
            bss(3, "home", Security::Open, -60),
            bss(4, "", Security::Wpa2, -40),
        ];
        let list = networks(
            &air,
            &[known("home", Security::Wpa2, 0, 1)],
            Some(&air[0].bssid),
            Some(Duration::from_millis(7)),
        );
        assert_eq!(
            (list.age_ms, list.hidden, list.networks.len()),
            (Some(7), 1, 2)
        );
        let home = &list.networks[0];
        assert_eq!(
            (
                home.access_points,
                home.signal_dbm,
                home.known,
                home.connected,
                home.channel
            ),
            (2, -50, true, true, 1)
        );
        assert!(!list.networks[1].known && !list.networks[1].connected);
    }

    #[test]
    fn a_penalty_grows_and_ends() {
        let (now, second) = (Instant::now(), Duration::from_secs(1));
        let mut penalties = Penalties::default();
        penalties.add(1, second, second * 3, now);
        assert!(
            penalties.holds(&1, now)
                && !penalties.holds(&1, now + second)
                && !penalties.holds(&2, now)
        );
        penalties.add(1, second, second * 3, now);
        assert!(!penalties.holds(&1, now + second * 2) && penalties.holds(&1, now + second));
        penalties.add(1, second, second * 3, now);
        assert!(!penalties.holds(&1, now + second * 3));
        penalties.remove(&1);
        assert!(!penalties.holds(&1, now));
    }
}
