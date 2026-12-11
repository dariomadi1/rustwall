//! Offline IP-to-country lookup for the connection map.
//!
//! Reads the DB-IP Lite country CSV (`start_ip,end_ip,country_code`), which is
//! CC BY 4.0 and fetched by `scripts/fetch-geo.sh` — never downloaded at
//! runtime, so addresses never leave the machine. IPv4 only; IPv6 rows are
//! skipped and reported as unlocated.

mod centroids;

pub use centroids::CENTROIDS;

/// A resolved location for one address.
#[derive(Debug, Clone, PartialEq)]
pub struct Location {
    pub code: String,
    pub name: String,
    pub lat: f32,
    pub lon: f32,
}

/// Country centroid by ISO alpha-2 code.
pub fn centroid(code: &str) -> Option<(&'static str, f32, f32)> {
    CENTROIDS
        .iter()
        .find(|(iso, _, _, _)| *iso == code)
        .map(|(_, name, lat, lon)| (*name, *lat, *lon))
}

#[derive(Debug, Default)]
pub struct GeoDb {
    /// Sorted by range start: (start, end, country code).
    ranges: Vec<(u32, u32, [u8; 2])>,
    skipped_v6: usize,
}

impl GeoDb {
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn skipped_v6(&self) -> usize {
        self.skipped_v6
    }

    /// Parse a DB-IP country CSV. Malformed lines are skipped rather than failing
    /// the whole load, so a partial download still yields a usable database.
    pub fn parse(text: &str) -> Self {
        let mut ranges = Vec::new();
        let mut skipped_v6 = 0usize;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split(',');
            let (Some(start), Some(end), Some(code)) = (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if start.contains(':') || end.contains(':') {
                skipped_v6 += 1;
                continue;
            }
            let (Some(start), Some(end)) = (ipv4_to_u32(start), ipv4_to_u32(end)) else {
                continue;
            };
            let bytes = code.trim().as_bytes();
            if bytes.len() != 2 {
                continue;
            }
            ranges.push((start, end, [bytes[0], bytes[1]]));
        }
        ranges.sort_by_key(|range| range.0);
        Self { ranges, skipped_v6 }
    }

    pub fn load(path: &str) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read geo database '{path}': {error}"))?;
        Ok(Self::parse(&text))
    }

    /// Resolve an IPv4 address to its country code, whether or not that country
    /// has a map point.
    pub fn country_code(&self, ip: &str) -> Option<String> {
        let value = ipv4_to_u32(ip)?;
        let index = match self.ranges.binary_search_by(|range| range.0.cmp(&value)) {
            Ok(found) => found,
            Err(0) => return None,
            Err(position) => position - 1,
        };
        let (start, end, code) = self.ranges[index];
        if value < start || value > end {
            return None;
        }
        std::str::from_utf8(&code).ok().map(str::to_string)
    }

    /// Resolve an IPv4 address to its country and centroid.
    ///
    /// Returns `None` when the address is not in the database *or* when the
    /// country has no centroid (small territories, `ZZ` for unknown). Use
    /// [`Self::country_code`] when only the country matters.
    pub fn lookup(&self, ip: &str) -> Option<Location> {
        let code = self.country_code(ip)?;
        let (name, lat, lon) = centroid(&code)?;
        Some(Location {
            code,
            name: name.to_string(),
            lat,
            lon,
        })
    }
}

/// Autonomous system information for one address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkInfo {
    pub asn: u32,
    pub organization: String,
}

/// DB-IP ASN Lite database: `start,end,asn,"organization"`.
#[derive(Debug, Default)]
pub struct AsnDb {
    /// (start, end, asn, organisation index)
    ranges: Vec<(u32, u32, u32, u32)>,
    organizations: Vec<String>,
}

impl AsnDb {
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    pub fn len(&self) -> usize {
        self.ranges.len()
    }

    pub fn load(path: &str) -> Result<Self, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|error| format!("cannot read ASN database '{path}': {error}"))?;
        Ok(Self::parse(&text))
    }

    pub fn parse(text: &str) -> Self {
        let mut ranges = Vec::new();
        let mut organizations: Vec<String> = Vec::new();
        let mut index: std::collections::HashMap<String, u32> = std::collections::HashMap::new();

        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields = split_csv(line);
            if fields.len() < 4 {
                continue;
            }
            if fields[0].contains(':') {
                continue; // IPv6
            }
            let (Some(start), Some(end), Ok(asn)) = (
                ipv4_to_u32(&fields[0]),
                ipv4_to_u32(&fields[1]),
                fields[2].trim().parse::<u32>(),
            ) else {
                continue;
            };
            let organization = fields[3].trim().to_string();
            let id = match index.get(&organization) {
                Some(id) => *id,
                None => {
                    let id = organizations.len() as u32;
                    organizations.push(organization.clone());
                    index.insert(organization, id);
                    id
                }
            };
            ranges.push((start, end, asn, id));
        }
        ranges.sort_by_key(|range| range.0);
        Self {
            ranges,
            organizations,
        }
    }

    pub fn lookup(&self, ip: &str) -> Option<NetworkInfo> {
        let value = ipv4_to_u32(ip)?;
        let index = match self.ranges.binary_search_by(|range| range.0.cmp(&value)) {
            Ok(found) => found,
            Err(0) => return None,
            Err(position) => position - 1,
        };
        let (start, end, asn, org) = self.ranges[index];
        if value < start || value > end {
            return None;
        }
        Some(NetworkInfo {
            asn,
            organization: self
                .organizations
                .get(org as usize)
                .cloned()
                .unwrap_or_default(),
        })
    }
}

/// Split one CSV row, honouring double quotes and RFC 4180 `""` escapes so
/// organisations with commas (`"Cloudflare, Inc."`) survive intact.
fn split_csv(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(character) = chars.next() {
        match character {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                current.push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => {
                fields.push(std::mem::take(&mut current));
            }
            _ => current.push(character),
        }
    }
    fields.push(current);
    fields
}

fn ipv4_to_u32(text: &str) -> Option<u32> {
    let ip: std::net::IpAddr = text.trim().parse().ok()?;
    match ip {
        std::net::IpAddr::V4(v4) => Some(u32::from(v4)),
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map(u32::from),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
0.0.0.0,0.255.255.255,ZZ
1.0.0.0,1.0.0.255,AU
8.8.8.0,8.8.8.255,US
2001:200::,2001:200:ffff:ffff:ffff:ffff:ffff:ffff,JP
";

    #[test]
    fn parses_and_looks_up_ranges() {
        let db = GeoDb::parse(SAMPLE);
        assert_eq!(db.len(), 3);
        assert_eq!(db.skipped_v6(), 1);

        let au = db.lookup("1.0.0.42").expect("in range");
        assert_eq!(au.code, "AU");
        assert!(au.lat < 0.0, "Australia is south of the equator");

        assert_eq!(db.lookup("8.8.8.8").unwrap().code, "US");
        assert!(db.lookup("9.9.9.9").is_none(), "outside every range");
        assert!(db.lookup("1.0.0.0").is_some(), "inclusive start");
        assert!(db.lookup("1.0.0.255").is_some(), "inclusive end");
    }

    #[test]
    fn country_code_survives_a_missing_centroid() {
        let db = GeoDb::parse(SAMPLE);
        // ZZ is a real range with no map point.
        assert_eq!(db.country_code("0.1.2.3").as_deref(), Some("ZZ"));
        assert!(db.lookup("0.1.2.3").is_none());
    }

    #[test]
    fn ipv6_is_reported_as_unlocated() {
        let db = GeoDb::parse(SAMPLE);
        assert!(db.lookup("2001:200::1").is_none());
    }

    #[test]
    fn every_centroid_is_in_range() {
        for (code, _, lat, lon) in CENTROIDS {
            assert!((-90.0..=90.0).contains(lat), "{code} latitude out of range");
            assert!(
                (-180.0..=180.0).contains(lon),
                "{code} longitude out of range"
            );
        }
    }

    #[test]
    fn asn_lookup_keeps_quoted_organisations_intact() {
        let sample = "\
1.0.0.0,1.0.0.255,13335,\"Cloudflare, Inc.\"
8.8.8.0,8.8.8.255,15169,\"Google LLC\"
2001:200::,2001:200:ffff::,2500,\"WIDE\"
";
        let db = AsnDb::parse(sample);
        assert_eq!(db.len(), 2, "IPv6 row skipped");

        let cloudflare = db.lookup("1.0.0.42").expect("in range");
        assert_eq!(cloudflare.asn, 13335);
        assert_eq!(cloudflare.organization, "Cloudflare, Inc.");

        let google = db.lookup("8.8.8.8").unwrap();
        assert_eq!(google.asn, 15169);
        assert_eq!(google.organization, "Google LLC");

        assert!(db.lookup("9.9.9.9").is_none());
        assert!(db.lookup("2001:200::1").is_none());
    }

    #[test]
    fn centroids_resolve_by_code() {
        let (name, _, _) = centroid("JP").expect("Japan present");
        assert_eq!(name, "Japan");
        assert!(centroid("ZZ").is_none());
    }
}
