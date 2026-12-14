use std::{
    fs::File,
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, anyhow, bail};
use ipnet::{IpNet, Ipv4Net};

const MAX_CIDR_FILE_BYTES: usize = 16 * 1024 * 1024;

/// Official Cloudflare published IPv4 and IPv6 ranges
/// (<https://www.cloudflare.com/ips-v4>, <https://www.cloudflare.com/ips-v6>).
const CLOUDFLARE_CIDRS: &[&str] = &[
    // IPv4
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    // IPv6
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// Private, loopback, link-local, and CGNAT address ranges.
const PRIVATE_RANGE_CIDRS: &[&str] = &[
    // IPv4
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "100.64.0.0/10",
    // IPv6
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

/// Fast, merged-interval CIDR matcher with O(log N), zero-allocation lookups.
///
/// IPv4-mapped IPv6 addresses and CIDRs (`::ffff:0:0/96` and narrower) are
/// canonicalized into IPv4 intervals on build and on lookup.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IpSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl IpSet {
    /// Builds an [`IpSet`] from inline entries (CIDRs, bare IPs, or presets
    /// `cloudflare` / `private_ranges`) and CIDR files.
    pub fn from_cidrs(entries: &[String], files: &[PathBuf]) -> Result<Self> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        for entry in entries {
            insert_spec(&mut v4, &mut v6, entry)
                .with_context(|| format!("invalid IP or CIDR {entry:?}"))?;
        }
        for path in files {
            load_cidr_file_into(path, &mut v4, &mut v6)?;
        }
        merge_u32(&mut v4);
        merge_u128(&mut v6);
        Ok(Self { v4, v6 })
    }

    /// Builds an [`IpSet`] from inline entries only.
    pub fn from_specs(entries: &[String]) -> Result<Self> {
        Self::from_cidrs(entries, &[])
    }

    /// Returns `true` when the set contains no IPv4 or IPv6 intervals.
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// Returns the number of merged IPv4 and IPv6 intervals in the set.
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Returns `true` when the merged intervals cover the entire IPv4 space (`0.0.0.0/0`)
    /// or the entire IPv6 space (`::/0`), including split CIDRs such as `0.0.0.0/1` + `128.0.0.0/1`.
    pub fn contains_all(&self) -> bool {
        self.v4 == [(0, u32::MAX)] || self.v6 == [(0, u128::MAX)]
    }

    /// Returns `true` if `ip` (after canonicalization) falls in any interval.
    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(addr) => contains_u32(&self.v4, u32::from(addr)),
            IpAddr::V6(addr) => contains_u128(&self.v6, u128::from(addr)),
        }
    }
}

/// Loads a single CIDR file into an [`IpSet`], stripping `#` comments,
/// skipping blank lines, enforcing the 16 MiB cap, and reporting `file:line`
/// on invalid entries.
pub fn load_cidr_file(path: &Path) -> Result<IpSet> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    load_cidr_file_into(path, &mut v4, &mut v6)?;
    merge_u32(&mut v4);
    merge_u128(&mut v6);
    Ok(IpSet { v4, v6 })
}

fn load_cidr_file_into(
    path: &Path,
    v4: &mut Vec<(u32, u32)>,
    v6: &mut Vec<(u128, u128)>,
) -> Result<()> {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options
        .open(path)
        .with_context(|| format!("could not open CIDR file {}", path.display()))?;
    if !file
        .metadata()
        .with_context(|| format!("could not stat CIDR file {}", path.display()))?
        .is_file()
    {
        bail!("CIDR file is not a regular file: {}", path.display());
    }
    let mut bytes = Vec::new();
    file.take((MAX_CIDR_FILE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .with_context(|| format!("could not read CIDR file {}", path.display()))?;
    if bytes.len() > MAX_CIDR_FILE_BYTES {
        bail!(
            "CIDR file exceeds {MAX_CIDR_FILE_BYTES} bytes: {}",
            path.display()
        );
    }
    let content = String::from_utf8(bytes)
        .with_context(|| format!("CIDR file is not valid UTF-8: {}", path.display()))?;
    let content = content.strip_prefix('\u{feff}').unwrap_or(&content);
    let mut seen_cloudflare = false;
    let mut seen_private_ranges = false;
    for (index, raw_line) in content.lines().enumerate() {
        let line_no = index + 1;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        for token in line.split_whitespace() {
            if token.eq_ignore_ascii_case("cloudflare") {
                if seen_cloudflare {
                    continue;
                }
                seen_cloudflare = true;
            } else if token.eq_ignore_ascii_case("private_ranges") {
                if seen_private_ranges {
                    continue;
                }
                seen_private_ranges = true;
            }
            insert_spec(v4, v6, token).map_err(|error| {
                anyhow!(
                    "{}:{line_no}: invalid IP or CIDR {token:?}: {error}",
                    path.display()
                )
            })?;
        }
    }
    Ok(())
}

fn insert_spec(v4: &mut Vec<(u32, u32)>, v6: &mut Vec<(u128, u128)>, spec: &str) -> Result<()> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        bail!("empty IP or CIDR entry");
    }
    if trimmed.eq_ignore_ascii_case("cloudflare") {
        for cidr in CLOUDFLARE_CIDRS {
            insert_single(v4, v6, cidr)?;
        }
        return Ok(());
    }
    if trimmed.eq_ignore_ascii_case("private_ranges") {
        for cidr in PRIVATE_RANGE_CIDRS {
            insert_single(v4, v6, cidr)?;
        }
        return Ok(());
    }
    insert_single(v4, v6, trimmed)
}

fn insert_single(v4: &mut Vec<(u32, u32)>, v6: &mut Vec<(u128, u128)>, entry: &str) -> Result<()> {
    let net = entry
        .parse::<IpNet>()
        .or_else(|_| entry.parse::<IpAddr>().map(IpNet::from))
        .map_err(|_| anyhow!("expected an IP address, CIDR, cloudflare, or private_ranges"))?;
    match net {
        IpNet::V4(net) => {
            v4.push((u32::from(net.network()), u32::from(net.broadcast())));
        }
        IpNet::V6(net) => {
            if net.prefix_len() >= 96
                && let Some(mapped_v4) = net.network().to_ipv4_mapped()
            {
                let v4_net = Ipv4Net::new(mapped_v4, net.prefix_len() - 96)
                    .expect("v6 prefix_len >= 96 yields valid v4 prefix");
                v4.push((u32::from(v4_net.network()), u32::from(v4_net.broadcast())));
            } else {
                v6.push((u128::from(net.network()), u128::from(net.broadcast())));
            }
        }
    }
    Ok(())
}

fn merge_u32(ranges: &mut Vec<(u32, u32)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable();
    let mut write = 0;
    for read in 1..ranges.len() {
        let (start, end) = ranges[read];
        if start <= ranges[write].1.saturating_add(1) {
            ranges[write].1 = ranges[write].1.max(end);
        } else {
            write += 1;
            ranges[write] = (start, end);
        }
    }
    ranges.truncate(write + 1);
}

fn merge_u128(ranges: &mut Vec<(u128, u128)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable();
    let mut write = 0;
    for read in 1..ranges.len() {
        let (start, end) = ranges[read];
        if start <= ranges[write].1.saturating_add(1) {
            ranges[write].1 = ranges[write].1.max(end);
        } else {
            write += 1;
            ranges[write] = (start, end);
        }
    }
    ranges.truncate(write + 1);
}

#[inline]
fn contains_u32(ranges: &[(u32, u32)], addr: u32) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= addr);
    idx > 0 && addr <= ranges[idx - 1].1
}

#[inline]
fn contains_u128(ranges: &[(u128, u128)], addr: u128) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= addr);
    idx > 0 && addr <= ranges[idx - 1].1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_overlapping_and_adjacent_intervals_including_bounds() {
        let set = IpSet::from_specs(&[
            "10.0.0.0/24".to_owned(),
            "10.0.1.0/24".to_owned(),
            "10.0.0.128/25".to_owned(),
            "255.255.255.254/31".to_owned(),
            "255.255.255.255".to_owned(),
            "2001:db8::/64".to_owned(),
            "2001:db8:0:1::/64".to_owned(),
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127".to_owned(),
        ])
        .unwrap();
        assert_eq!(set.v4.len(), 2);
        assert_eq!(set.v6.len(), 2);
        assert!(set.contains("10.0.0.1".parse().unwrap()));
        assert!(set.contains("10.0.1.255".parse().unwrap()));
        assert!(!set.contains("10.0.2.0".parse().unwrap()));
        assert!(set.contains("255.255.255.255".parse().unwrap()));
        assert!(set.contains("2001:db8:0:1::beef".parse().unwrap()));
        assert!(!set.contains("2001:db8:0:2::1".parse().unwrap()));
        assert!(set.contains("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()));
    }

    #[test]
    fn canonicalizes_ipv4_mapped_ipv6_addresses_and_cidrs() {
        let set = IpSet::from_specs(&[
            "::ffff:192.0.2.0/120".to_owned(),
            "::ffff:198.51.100.7".to_owned(),
        ])
        .unwrap();
        assert_eq!(set.v4.len(), 2);
        assert!(set.v6.is_empty());
        assert!(set.contains("192.0.2.42".parse().unwrap()));
        assert!(set.contains("::ffff:192.0.2.42".parse().unwrap()));
        assert!(set.contains("198.51.100.7".parse().unwrap()));
        assert!(set.contains("::ffff:198.51.100.7".parse().unwrap()));
        assert!(!set.contains("192.0.3.1".parse().unwrap()));

        let all_v4 = IpSet::from_specs(&["::ffff:0:0/96".to_owned()]).unwrap();
        assert_eq!(all_v4.v4, vec![(0, u32::MAX)]);
        assert!(all_v4.contains("8.8.8.8".parse().unwrap()));
        assert!(all_v4.contains("::ffff:8.8.8.8".parse().unwrap()));
        assert!(!all_v4.contains("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn presets_cloudflare_and_private_ranges_match_expected_ips() {
        let cf = IpSet::from_specs(&["cloudflare".to_owned()]).unwrap();
        assert!(cf.contains("104.16.0.1".parse().unwrap()));
        assert!(cf.contains("173.245.48.5".parse().unwrap()));
        assert!(cf.contains("2606:4700::1111".parse().unwrap()));
        assert!(cf.contains("::ffff:104.24.1.1".parse().unwrap()));
        assert!(!cf.contains("1.1.1.1".parse().unwrap()));
        assert!(!cf.contains("10.0.0.1".parse().unwrap()));

        let priv_set = IpSet::from_specs(&["private_ranges".to_owned()]).unwrap();
        for addr in [
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(priv_set.contains(addr.parse().unwrap()), "{addr}");
        }
        assert!(!priv_set.contains("172.32.0.1".parse().unwrap()));
        assert!(!priv_set.contains("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn loads_cidr_file_with_comments_and_reports_file_line_errors() {
        let dir = std::env::temp_dir().join(format!(
            "raddy-ipset-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.txt");
        std::fs::write(
            &good,
            "\u{feff}# full line comment\n\n  185.0.0.0/16 # inline comment\n2001:db8::1\ncloudflare # preset\n",
        )
        .unwrap();
        let set = IpSet::from_cidrs(&[], std::slice::from_ref(&good)).unwrap();
        assert!(set.contains("185.0.12.34".parse().unwrap()));
        assert!(set.contains("2001:db8::1".parse().unwrap()));
        assert!(set.contains("104.16.1.1".parse().unwrap()));

        let bad = dir.join("bad.txt");
        std::fs::write(&bad, "# header\n10.0.0.0/8\nnot-an-ip\n").unwrap();
        let err = IpSet::from_cidrs(&[], std::slice::from_ref(&bad))
            .unwrap_err()
            .to_string();
        assert!(err.contains(":3:"), "{err}");
        assert!(err.contains("not-an-ip"), "{err}");

        let empty = dir.join("empty.txt");
        std::fs::write(&empty, "# only comments\n\n").unwrap();
        let empty_set = load_cidr_file(&empty).unwrap();
        assert!(empty_set.is_empty());
        assert_eq!(empty_set.len(), 0);
        assert!(!empty_set.contains("127.0.0.1".parse().unwrap()));

        assert!(load_cidr_file(&dir).is_err());
        assert!(load_cidr_file(&dir.join("missing.txt")).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_is_empty_and_slash_zero_matches_full_family() {
        let empty = IpSet::default();
        assert!(empty.is_empty());
        assert!(!empty.contains("0.0.0.0".parse().unwrap()));
        assert!(!empty.contains("::".parse().unwrap()));

        let all_v4 = IpSet::from_specs(&["0.0.0.0/0".to_owned()]).unwrap();
        assert!(all_v4.contains_all());
        assert!(all_v4.contains("0.0.0.0".parse().unwrap()));
        assert!(all_v4.contains("255.255.255.255".parse().unwrap()));
        assert!(!all_v4.contains("::1".parse().unwrap()));

        let all_v6 = IpSet::from_specs(&["::/0".to_owned()]).unwrap();
        assert!(all_v6.contains_all());
        assert!(all_v6.contains("::".parse().unwrap()));
        assert!(all_v6.contains("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()));
        assert!(!all_v6.contains("1.1.1.1".parse().unwrap()));

        let split_v4 =
            IpSet::from_specs(&["0.0.0.0/1".to_owned(), "128.0.0.0/1".to_owned()]).unwrap();
        assert!(split_v4.contains_all());
        let split_v6 = IpSet::from_specs(&["::/1".to_owned(), "8000::/1".to_owned()]).unwrap();
        assert!(split_v6.contains_all());
        let partial =
            IpSet::from_specs(&["10.0.0.0/8".to_owned(), "2001:db8::/32".to_owned()]).unwrap();
        assert!(!partial.contains_all());
    }

    #[test]
    fn oversized_multibyte_utf8_cidr_file_reports_size_limit() {
        let dir = std::env::temp_dir().join(format!(
            "raddy-ipset-oversized-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let oversized = dir.join("big.txt");
        // Place a 4-byte UTF-8 character across the MAX_CIDR_FILE_BYTES + 1 boundary
        // so reading MAX_CIDR_FILE_BYTES + 1 bytes splits the character mid-sequence.
        let mut data = Vec::with_capacity(MAX_CIDR_FILE_BYTES + 4);
        data.extend_from_slice(b"# ");
        data.resize(MAX_CIDR_FILE_BYTES - 1, b'a');
        data.extend_from_slice("🚀".as_bytes());
        assert_eq!(data.len(), MAX_CIDR_FILE_BYTES + 3);
        std::fs::write(&oversized, &data).unwrap();

        let err = load_cidr_file(&oversized).unwrap_err().to_string();
        assert!(err.contains("exceeds"), "{err}");
        assert!(err.contains(&MAX_CIDR_FILE_BYTES.to_string()), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn repeated_presets_in_cidr_file_are_deduplicated_during_load() {
        let dir = std::env::temp_dir().join(format!(
            "raddy-ipset-preset-dedup-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("presets.cidr");
        let repeated = "cloudflare private_ranges\n".repeat(10_000);
        std::fs::write(&path, repeated).unwrap();

        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        load_cidr_file_into(&path, &mut v4, &mut v6).unwrap();
        assert_eq!(
            v4.len() + v6.len(),
            CLOUDFLARE_CIDRS.len() + PRIVATE_RANGE_CIDRS.len(),
            "repeated presets must expand at most once"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
