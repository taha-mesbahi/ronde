//! Which programs talk to the outside, and to whom. Read from the kernel: no traffic is opened,
//! slowed down or sent anywhere, not even to find the name behind an address.
use crate::mac::{self, Remote, Signature};
use crate::store::read_untrusted;
use jiff::Timestamp;
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Enough to understand, few enough to stay small in memory.
const MOST_REMOTES: usize = 100;
const MOST_TALKERS: usize = 1_000;

#[derive(Clone, Debug)]
pub struct Talker {
    pub signature: Signature,
    pub remotes: BTreeSet<Remote>,
    pub first: Timestamp,
    pub last: Timestamp,
    /// Connected at the last look.
    pub is_active: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Network {
    pub talkers: BTreeMap<PathBuf, Talker>,
}

/// True for an address on the internet, or on the local network. Not for this Mac itself.
pub fn is_outside(address: IpAddr) -> bool {
    let nearby = match address {
        IpAddr::V4(address) => address.is_link_local() || address.is_broadcast(),
        IpAddr::V6(address) => address.is_unicast_link_local(),
    };
    !(address.is_loopback() || address.is_unspecified() || address.is_multicast() || nearby)
}

/// True for the internet only.
pub fn is_internet(address: IpAddr) -> bool {
    is_outside(address)
        && match address {
            IpAddr::V4(address) => !address.is_private(),
            IpAddr::V6(address) => !address.is_unique_local(),
        }
}

/// Every connection to the outside, by program.
pub fn connections() -> HashMap<PathBuf, BTreeSet<Remote>> {
    let found: Vec<(PathBuf, Vec<Remote>)> = mac::pids()
        .par_iter()
        .filter_map(|pid| {
            let remotes: Vec<Remote> =
                mac::connections(*pid).into_iter().filter(|remote| is_outside(remote.address)).collect();
            if remotes.is_empty() { None } else { Some((mac::path_of(*pid)?, remotes)) }
        })
        .collect();
    let mut by_program: HashMap<PathBuf, BTreeSet<Remote>> = HashMap::new();
    for (program, remotes) in found {
        by_program.entry(program).or_default().extend(remotes);
    }
    by_program
}

impl Network {
    /// Adds what is connected now. Returns the programs seen for the first time.
    pub fn update(
        &mut self,
        now: HashMap<PathBuf, BTreeSet<Remote>>,
        mut signature: impl FnMut(&Path) -> Signature,
    ) -> Vec<PathBuf> {
        let time = Timestamp::now();
        self.talkers.values_mut().for_each(|talker| talker.is_active = false);
        let mut new = Vec::new();
        for (program, remotes) in now {
            let is_known = self.talkers.contains_key(&program);
            if !is_known && self.talkers.len() >= MOST_TALKERS {
                continue;
            }
            let talker = self.talkers.entry(program.clone()).or_insert_with(|| Talker {
                signature: signature(&program),
                remotes: BTreeSet::new(),
                first: time,
                last: time,
                is_active: true,
            });
            talker.is_active = true;
            talker.last = time;
            for remote in remotes {
                if talker.remotes.len() < MOST_REMOTES {
                    talker.remotes.insert(remote);
                }
            }
            if !is_known {
                new.push(program);
            }
        }
        new
    }
}

/// Addresses used by attackers, from lists such as those of abuse.ch: one address or range per line.
#[derive(Default)]
pub struct Servers {
    addresses: HashSet<IpAddr>,
    /// First address and number of fixed bits.
    ranges: Vec<(u128, u32)>,
}

impl Servers {
    /// Reads every `.txt` file of this folder.
    pub fn load(folder: &Path) -> Servers {
        const LARGEST: u64 = 64 * 1024 * 1024;
        let files = folder.read_dir().into_iter().flatten().flatten().map(|entry| entry.path());
        let lists = files.filter(|file| file.extension().is_some_and(|extension| extension == "txt"));
        let mut servers = Servers::default();
        for list in lists.filter_map(|file| read_untrusted(&file, LARGEST).ok()) {
            servers.add(&String::from_utf8_lossy(&list));
        }
        servers
    }

    /// Returns how many addresses and ranges were understood.
    pub fn add(&mut self, list: &str) -> usize {
        let before = self.len();
        for line in list.lines() {
            let Some(word) = line.split([' ', '\t', ',', '#', ';']).next() else { continue };
            let (address, bits) = word.split_once('/').map_or((word, None), |(address, bits)| (address, Some(bits)));
            // This Mac, the local network and nonsense are never dangerous servers.
            let Some(address) = address.parse::<IpAddr>().ok().filter(|address| is_internet(*address)) else {
                continue;
            };
            let width = if address.is_ipv4() { 32 } else { 128 };
            match bits.map(str::parse::<u32>) {
                None => drop(self.addresses.insert(address)),
                // Very wide ranges would accuse half of the internet.
                Some(Ok(bits)) if (8..=width).contains(&bits) => {
                    let bits = bits + 128 - width;
                    self.ranges.push((number(address) & mask(bits), bits));
                }
                Some(_) => {}
            }
        }
        self.len() - before
    }

    pub fn len(&self) -> usize {
        self.addresses.len() + self.ranges.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        let number = number(address);
        self.addresses.contains(&address) || self.ranges.iter().any(|(start, bits)| number & mask(*bits) == *start)
    }
}

/// IPv4 addresses are placed where IPv6 keeps a room for them, so that one way of counting is enough.
fn number(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => address.to_ipv6_mapped().to_bits(),
        IpAddr::V6(address) => address.to_bits(),
    }
}

fn mask(bits: u32) -> u128 {
    u128::MAX.checked_shl(128 - bits).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_what_is_outside() {
        let address = |text: &str| text.parse::<IpAddr>().unwrap();
        for here in ["127.0.0.1", "::1", "0.0.0.0", "169.254.3.4", "fe80::1", "224.0.0.251", "ff02::fb"] {
            assert!(!is_outside(address(here)), "{here}");
        }
        assert!(is_outside(address("192.168.1.10")) && !is_internet(address("192.168.1.10")));
        assert!(is_internet(address("93.184.216.34")) && is_internet(address("2606:4700::1111")));
    }

    #[test]
    fn recognises_the_servers_of_a_list() {
        let mut servers = Servers::default();
        let list = "# dangerous\n203.0.113.7\n198.51.100.0/24 ; range\n2001:db8::/32\n10.0.0.1\n0.0.0.0/0\nnonsense\n";
        assert_eq!(servers.add(list), 3);
        let found = |address: &str| servers.contains(address.parse().unwrap());
        assert!(found("203.0.113.7") && found("198.51.100.200") && found("2001:db8::9"));
        assert!(!found("203.0.113.8") && !found("198.51.101.1") && !found("10.0.0.1") && !found("1.1.1.1"));
    }

    #[test]
    fn a_program_is_new_only_once() {
        let program = PathBuf::from("/Applications/A.app/Contents/MacOS/A");
        let seen = |port| {
            let remote = Remote { address: "93.184.216.34".parse().unwrap(), port };
            HashMap::from([(program.clone(), BTreeSet::from([remote]))])
        };
        let mut network = Network::default();
        assert_eq!(network.update(seen(443), |_| Signature::Identified), std::slice::from_ref(&program));
        assert!(network.update(seen(80), |_| unreachable!()).is_empty());
        assert_eq!(network.talkers[&program].remotes.len(), 2);
        network.update(HashMap::new(), |_| unreachable!());
        assert!(!network.talkers[&program].is_active);
        for port in 1..500 {
            network.update(seen(port), |_| unreachable!());
        }
        assert_eq!(network.talkers[&program].remotes.len(), MOST_REMOTES);
    }
}
