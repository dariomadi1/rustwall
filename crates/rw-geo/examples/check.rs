fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).expect("path to dbip country csv");
    let db = rw_geo::GeoDb::load(path).expect("load country db");
    println!("country ranges={} skipped_v6={}", db.len(), db.skipped_v6());

    let asn = args.get(2).and_then(|path| rw_geo::AsnDb::load(path).ok());
    if let Some(asn) = &asn {
        println!("asn ranges={}", asn.len());
    }

    for ip in [
        "8.8.8.8",
        "1.1.1.1",
        "142.251.154.4",
        "43.169.32.32",
        "127.0.0.1",
    ] {
        let country = match db.lookup(ip) {
            Some(loc) => format!("{} ({:.1},{:.1})", loc.code, loc.lat, loc.lon),
            None => "unresolved".to_string(),
        };
        let network = match asn.as_ref().and_then(|db| db.lookup(ip)) {
            Some(info) => format!("AS{} {}", info.asn, info.organization),
            None => "-".to_string(),
        };
        println!("{ip:>16}  country={country:<22} network={network}");
    }
}
